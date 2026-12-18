"""Offline tests. All helper reads and writes use a temporary fixture tree."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

PKG = Path(__file__).resolve().parents[2] / 'package/zte/luci-app-zte-sqm'
HELPER = PKG / 'root/usr/sbin/zte-npu-status'


class HelperTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        source = HELPER.read_text()
        for tree in ('/sys/', '/proc/', '/etc/'):
            source = source.replace(tree, str(self.root) + tree)
        self.write('helper', source, True)
        self.write('uci', '''#!/bin/sh
[ "$1" != -q ] || shift
case "$1" in
    changes) [ ! -e dirty ] || echo pending ;;
    get)
        case "$2" in
            cpufreq.global) exit 1 ;;
            "cpufreq.@cpufreq[0]"|"firewall.@defaults[0]") echo section ;;
            *) cat "$2" 2>/dev/null ;;
        esac ;;
    set) echo "${2#*=}" > "${2%%=*}" ;;
    commit|delete) exit 0 ;;
    *) exit 1 ;;
esac
''', True)
        self.write('sysctl', '#!/bin/sh\necho cubic\n', True)
        self.write('nft', '#!/bin/sh\nexit 1\n', True)
        self.write('etc/init.d/firewall', '#!/bin/sh\nexit 7\n', True)
        self.policy = 'sys/devices/system/cpu/cpufreq/policy0/'
        for key, value in [('available_governors', 'performance schedutil'),
                           ('available_frequencies', '500000 688128 1000000 1100000 1200000 1300000'),
                           ('governor', 'schedutil'), ('min_freq', '500000'), ('max_freq', '1000000')]:
            self.write(self.policy + 'scaling_' + key, value + '\n')

    def write(self, name, data, executable=False):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
        if executable:
            path.chmod(0o755)

    def invoke(self, *args):
        return subprocess.run([str(self.root / 'helper'), *args], capture_output=True,
                              text=True, timeout=4, cwd=self.root, env=dict(os.environ, PATH=f'{self.root}:/usr/bin:/bin'))

    def status(self):
        result = self.invoke('status')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('private_fixture', result.stdout)
        return json.loads(result.stdout)

    def test_unavailable(self):
        self.assertTrue(os.access(HELPER, os.X_OK))
        status = self.status()
        self.assertIsNone(status['offload']['ready'])
        self.write('uci', '#!/bin/sh\nexit 1\n', True)
        self.assertIsNone(self.status()['offload']['flow_offloading'])
        self.assertEqual(status['wifi'], dict(mode=None, woe_enabled=None, stas=None, zcam=None,
                         bands=[dict(en=None, batches=None, hw_free=None)] * 2))

    def test_runtime_flow_sources(self):
        absent = self.status()['offload']
        for name in ('flowtable_hw', 'fullcone_active', 'conntrack_hw', 'conntrack_total'):
            self.assertIsNone(absent[name])
        self.write('nft', '#!/bin/sh\ncase "$2" in\n  chain) echo "masquerade fullcone";;\n  flowtable) echo "flags offload";;\n  *) exit 1;;\nesac\n', True)
        self.write('proc/net/nf_conntrack', 'x [OFFLOAD]\nx [HW_OFFLOAD]\nx [OFFLOAD] [HW_OFFLOAD]\nx\n')
        data = self.status()['offload']
        self.assertTrue(data['fullcone_active'])
        self.assertTrue(data['flowtable_hw'])
        self.assertEqual([data[k] for k in ('conntrack_total', 'conntrack_offload', 'conntrack_hw')], [4, 3, 2])
        self.write('nft', '#!/bin/sh\necho "ordinary masquerade"\n', True)
        data = self.status()['offload']
        self.assertIs(data['flowtable_hw'], False)
        self.assertIs(data['fullcone_active'], False)
        # host_sync appears after active flow rows in zx279133-flows debugfs.
        self.write('sys/kernel/debug/zx279133-flows-19000000.ethernet',
                   '0123456789abcdef0123456789abcdef up full wanid 1 pppoe 1 tun4in6 0 snat 1 snat6 0 dnat6 0 age 1 wan_vlan 0 queue 4 zcam 0/0/1\n'
                   'fedcba9876543210fedcba9876543210 down full wanid 1 pppoe 1 tun4in6 0 snat 0 snat6 0 dnat6 0 age 1 wan_vlan 0 queue 4 ddr 7\n'
                   'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa lan multi wanid 0 pppoe 0 tun4in6 0 snat 0 snat6 0 dnat6 0 age 1 wan_vlan 0 queue 1 zcam 0/0/2\n'
                   'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb retired packets 10 ip_bytes 1000\n'
                   'cccccccccccccccccccccccccccccccc up refused pppoe tun4in6 0\n'
                   'host_sync pending 2 error -5 zcam_used 142\n'
                   'host 02:00:00:00:00:aa port 1 zcam 0/0/3 flows 3\n')
        raw_res = self.invoke('status')
        self.assertEqual(raw_res.returncode, 0, raw_res.stderr)
        self.assertNotIn('02:00:00:00:00:aa', raw_res.stdout + raw_res.stderr)
        self.assertNotIn('0123456789abcdef', raw_res.stdout + raw_res.stderr)
        fl = json.loads(raw_res.stdout)['offload']
        self.assertEqual((fl['zcam_used'], fl['hw_flows'], fl['pending'], fl['error']), (142, 3, 2, -5))

    def test_single_pass_telemetry_and_hwmon(self):
        eth = 'sys/devices/platform/soc/19000000.ethernet/'
        self.write(eth + 'offload_info', 'api=2 ready=1 ikey_depth=512 stat_depth=256 age_depth=128 ddr_bytes=16777216\n')
        self.write(eth + 'npu_qos', 'enabled=1 seddr_mb=32 plcr_buckets=2028\n')
        self.write(eth + 'npu_esp_rss', 'active=1 ipv6=1\n')
        self.write(eth + 'wan_ports', 'pon\nlan1\n')
        self.write('sys/class/hwmon/hwmon0/name', 'zx279133_pvt\n')
        self.write('sys/class/hwmon/hwmon0/temp1_input', '49350\n')
        self.write('sys/class/hwmon/hwmon1/name', 'mt7996_phy0.0\n')
        self.write('sys/class/hwmon/hwmon1/temp1_input', '41240\n')
        self.write('sys/class/hwmon/hwmon2/name', 'mt7996_phy0.1\n')
        self.write('sys/class/hwmon/hwmon2/temp1_input', '45960\n')
        self.write('proc/meminfo', 'MemTotal:       496000 kB\nMemAvailable:   310000 kB\n')
        self.write('proc/swaps', 'Filename\tType\tSize\tUsed\tPriority\n/dev/zram0\tpartition\t100000\t1200\t100\n')
        self.write('proc/loadavg', '0.18 0.12 0.08 1/92 420\n')
        self.write('proc/uptime', '5960.42 11000.00\n')
        st = self.status()
        off, sys = st['offload'], st['system']
        self.assertTrue(off['ready'])
        self.assertEqual((off['api'], off['ikey_depth'], off['stat_depth'], off['age_depth'], off['ddr_mb']),
                         (2, 512, 256, 128, 16))
        self.assertEqual((off['qos_enabled'], off['seddr_mb'], off['plcr_buckets'], off['esp_rss'], off['esp_ipv6']),
                         (True, 32, 2028, True, True))
        self.assertEqual(off['wan_ports'], 'pon lan1')
        self.assertEqual((sys['temp_cpu_c'], sys['temp_wifi24_c'], sys['temp_wifi5_c']), (49.4, 41.2, 46.0))
        self.assertEqual((sys['mem_total_kb'], sys['mem_used_kb'], sys['mem_avail_kb'],
                          sys['zram_total_kb'], sys['zram_used_kb']),
                         (496000, 186000, 310000, 100000, 1200))
        self.assertEqual((sys['load1'], sys['uptime_sec']), ('0.18', 5960))
        # Thermal zone fallback when zx279133_pvt hwmon is absent.
        (self.root / 'sys/class/hwmon/hwmon0/name').unlink()
        self.write('sys/class/thermal/thermal_zone0/temp', '50249\n')
        self.assertEqual(self.status()['system']['temp_cpu_c'], 50.2)

    def test_firewall_readback(self):
        self.write('firewall.@defaults[0].flow_offloading', 'yes\n')
        self.write('firewall.@defaults[0].flow_offloading_hw', 'on\n')
        self.write('nft', '#!/bin/sh\n[ "$2" = flowtables ] || exit 1\n', True)
        off = self.status()['offload']
        self.assertTrue(off['flow_offloading'])
        self.assertTrue(off['flow_offloading_hw'])
        self.assertIs(off['flowtable_hw'], False)
        self.write('firewall.@defaults[0].flow_offloading', 'malformed\n')
        self.write('nft', '#!/bin/sh\n[ "$2" = flowtables ] || exit 1\necho "flowtable ft {"\n', True)
        off = self.status()['offload']
        self.assertIsNone(off['flow_offloading'])
        self.assertIsNone(off['flowtable_hw'])

    def test_bridge_spi_and_legacy(self):
        base = 'sys/bus/spi/devices/'
        legacy = 'sys/devices/platform/soc/19000000.ethernet/zx279201_status'
        self.write(base + 'spi0.0/of_node/compatible', 'zte,zx279201-other\0')
        self.write(base + 'spi0.0/ethernet_links', 'ready=1\n')
        self.assertIsNone(self.status()['offload']['zx279201_ready'])
        self.write(legacy, 'ready=1 chip_id=fixture xmac2_10g_link=0 xmac3_phy_link=1\n')
        old = self.status()['offload']
        self.assertEqual(old['zx279201_chip_id'], 'fixture')
        self.assertIs(old['zx279201_10g_link'], False)
        device = base + 'spi7.2/'
        self.write(device + 'of_node/compatible', 'vendor,other\0zte,zx279201\0')
        self.write('sys/class/net/lan1/speed', '2500\n')
        header = ('cpu_10g_pll_locked=1 cpu_10g_cdr_locked=1 rj45_2500basex_pll_locked=1\n'
                  'innerport_status=0x3 innerport_xmac0_link=1 rj45_xmac3_link=1\n')
        phy = 'rj45_link=1 rj45_speed_mbps=1000 rj45_duplex=full\n'
        self.write(device + 'ethernet_links', header + phy)
        data = self.status()
        info = data['offload']
        self.assertEqual(info['zx279201_chip_id'], '')
        for key in ('ready', '10g_link', '2500basex_link', 'phy_link'):
            self.assertIs(info['zx279201_' + key], True)
        self.assertEqual(info['zx279201_speed_mbps'], 1000)
        self.assertEqual(info['zx279201_duplex'], 'full')
        self.assertEqual(data['ports'][0]['speed'], 1000)
        self.write(device + 'ethernet_links', header.replace('cdr_locked=1', 'cdr_locked=0') + phy)
        info = self.status()['offload']
        self.assertIs(info['zx279201_ready'], True)
        self.assertIs(info['zx279201_10g_link'], False)
        self.assertIs(info['zx279201_phy_link'], True)
        for tail, link in [('rj45_phy_error=-5', None), ('rj45_link=0 rj45_speed_mbps=0', False)]:
            self.write(device + 'ethernet_links', header + tail + '\n')
            data = self.status()
            self.assertIs(data['offload']['zx279201_10g_link'], True)
            self.assertIs(data['offload']['zx279201_phy_link'], link)
            self.assertIsNone(data['offload']['zx279201_speed_mbps'])
            self.assertIs(data['ports'][0]['up'], link)
            self.assertEqual(data['ports'][0]['speed'], -1)

    def test_modes_and_counters(self):
        for mode, enabled in [('idm-direct-d15', 0), ('woe-hw-d16', 1), ('linux-sw-only', 0)]:
            self.write('sys/kernel/debug/zx279133_wifi',
                       f'soc=zx279133 mode={mode} woe_enabled={enabled}\nprivate_fixture\n')
            self.write('sys/kernel/debug/zx279133_woe',
                       f'woe1: en={enabled} batches=0\nwoe0: en={enabled} batches=27\n')
            self.write('sys/module/mt7996e/parameters/zte_qidx',
                       'woe0: tx_calls=48 hw_free=51\nwoe1: hw_free=invalid\n')
            self.assertEqual(self.status()['wifi'], dict(mode=mode, woe_enabled=bool(enabled), stas=None, zcam=None,
                             bands=[dict(en=bool(enabled), batches=27, hw_free=51),
                                    dict(en=bool(enabled), batches=0, hw_free=None)]))

    def radio_fixture(self, inventory, stations='', state='ENABLED', mld=False):
        self.write('sys/kernel/debug/zx279133_wifi',
                   'soc=zx279133 mode=woe-hw-d16 woe_enabled=1 stas=' +
                   ('0(zcam=0,mul=0)' if mld else '7(zcam=7,mul=7)') + '\n')
        self.write('inventory', inventory)
        self.write('stations', stations)
        self.write('iw', '''#!/bin/sh
echo iw >> reads
if [ "$#" = 1 ] && [ "$1" = dev ]; then cat inventory; exit; fi
if [ "$1" = dev ] && [ "$3 $4" = "station dump" ]; then cat stations; exit; fi
exit 1
''', True)
        self.write('hostapd_cli', '''#!/bin/sh
echo hostapd >> reads
echo state=''' + state + '''
case "$2" in
    ap5) echo freq=5220; echo channel=44; echo "bss[0]=ap5" ;;
    ap2) echo freq=2437; echo channel=6; echo "bss[0]=ap2" ;;
    mld)
        [ "$3" = -l ] || exit 1
        echo link_id="$4"
        if [ "$4" = 0 ]; then echo freq=2412; echo channel=1; else echo freq=5220; echo channel=44; fi ;;
    *) exit 1 ;;
esac
echo "ssid[0]=private_fixture"
''', True)

    def test_authorized_maxima_and_dfs(self):
        inventory = 'Interface ap5\ntype AP\nchannel 44 (5220 MHz), width: 160 MHz, center1: 5250 MHz\n'
        self.radio_fixture(inventory, '''Station private_fixture (on ap5)
tx bitrate: 6.0 MBit/s
rx bitrate: 2401.9 MBit/s 160MHz HE-MCS 11
authorized: yes
Station private_fixture (on ap5)
authorized: yes
tx bitrate: 2593.5 MBit/s 160MHz EHT-MCS 12
rx bitrate: 72.2 MBit/s MCS 7
Station private_fixture (on ap5)
authorized: no
tx bitrate: 5000 MBit/s
''')
        data = self.status()['wifi']
        self.assertEqual((data['stas'], data['zcam']), (7, 7))
        band = data['bands'][1]
        self.assertEqual((band['channel'], band['width_mhz'], band['ap_state']), (44, 160, 'ENABLED'))
        self.assertEqual((band['authorized'], band['up_mbps'], band['down_mbps']), (2, 2401.9, 2593.5))
        self.assertIsNone(data['bands'][0].get('channel'))
        self.radio_fixture(inventory, state='DFS')
        band = self.status()['wifi']['bands'][1]
        self.assertEqual(band['ap_state'], 'DFS')
        self.assertIsNone(band['authorized'])
        self.assertEqual((self.root / 'reads').read_text().splitlines().count('iw'), 3)

    def test_radio_failure_and_timeout(self):
        inventory = 'Interface ap2\ntype AP\nchannel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz\n'
        self.radio_fixture(inventory)
        band = self.status()['wifi']['bands'][0]
        self.assertEqual(band['authorized'], 0)
        self.assertIsNone(band['up_mbps'])
        self.write('stations', 'Station private_fixture (on ap2)\ntx bitrate: 6.0 MBit/s\n')
        self.assertIsNone(self.status()['wifi']['bands'][0]['authorized'])
        self.write('hostapd_cli', '#!/bin/sh\necho state=ENABLED\necho freq=5220\necho channel=44\necho "bss[0]=ap2"\n', True)
        self.assertIsNone(self.status()['wifi']['bands'][0]['ap_state'])
        self.write('hostapd_cli', '#!/bin/sh\necho state=ENABLED\necho freq=2437\necho channel=6\necho "bss[0]=ap2"\nexec sleep 6\n', True)
        self.assertIsNone(self.status()['wifi']['bands'][0]['ap_state'])

    def test_mld_and_ambiguous_band(self):
        inventory = '''Interface mld
type AP
MLD with links:
- link ID  0 link addr private_fixture
channel 1 (2412 MHz), width: 20 MHz, center1: 2412 MHz
- link ID  1 link addr private_fixture
channel 44 (5220 MHz), width: 160 MHz, center1: 5250 MHz
'''
        self.radio_fixture(inventory, mld=True)
        wifi = self.status()['wifi']
        self.assertEqual((wifi['stas'], wifi['zcam']), (0, 0))
        self.assertEqual([b['channel'] for b in wifi['bands']], [1, 44])
        for band in wifi['bands']:
            self.assertTrue(band['mld'])
            self.assertEqual(band['ap_state'], 'ENABLED')
            self.assertIsNone(band['up_mbps'])
            self.assertIsNone(band['authorized'])
        self.assertEqual((self.root / 'reads').read_text().splitlines(), ['iw', 'hostapd', 'hostapd'])
        self.write('inventory', inventory + 'Interface ap5\ntype AP\nchannel 44 (5220 MHz), width: 80 MHz,\n')
        self.assertIsNone(self.status()['wifi']['bands'][1].get('channel'))

    def test_woe_peer_evidence(self):
        # The second snapshot follows the existing iw inventory, without a
        # persistent cache or a second radio command.
        tx = 'sys/kernel/debug/ieee80211/phy3/mt76/woe_tx'
        self.write('iw', f'#!/bin/sh\ncp next {tx}\n', True)
        self.write('sys/kernel/debug/zx279133_wifi',
                   'soc=zx279133 mode=woe-hw-d16 woe_enabled=1 stas=3(zcam=0,mul=0)\n')

        def row(mac, wcid, link, hw, host, mlo, links, port):
            return (f'02:00:00:00:00:{mac:02x} wcid={wcid} band={link} sta_hw={hw} sta_host={host} '
                    f'stat1=0 peer_mlo={mlo} valid_links={links} link_valid={int(links>0)} '
                    f'link_id={link} mld5_ptk_ready=1 woe_vport={port}\n')

        header = 'polls=120 deferred=0\n'
        first = (header + row(1, 3, 0, 8, 10, 1, 3, 0) + row(1, 4, 1, 2, 20, 1, 3, 17)
                 + row(2, 5, 1, 1, 8, 0, 2, 19) + row(3, 9, 0, 15, 50, 0, 0, 0))
        second = (header + row(1, 4, 1, 5, 20, 1, 3, 17) + row(1, 3, 0, 9, 17, 1, 3, 0)
                  + row(2, 5, 1, 1, 10, 0, 2, 19) + row(3, 9, 0, 15, 51, 0, 0, 0))
        self.write(tx, first)
        self.write('next', second)
        result = self.invoke('status')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('02:00:', result.stdout + result.stderr)
        self.assertNotIn('wcid', result.stdout)
        self.assertNotIn('woe_vport', result.stdout)
        wifi = json.loads(result.stdout)['wifi']
        self.assertEqual((wifi['stas'], wifi['zcam']), (3, 0))
        self.assertEqual(wifi['peers'], {
            'mlo': dict(seen=1, requested=1, hw_free=14, hw_delta=4, host_delta=7),
            'mld_single': dict(seen=1, requested=1, hw_free=1, hw_delta=0, host_delta=2),
            'ordinary': dict(seen=1, requested=0, hw_free=15, hw_delta=0, host_delta=1)})
        # A new WCID, reassigned MAC, changing port, counter reset or driver
        # restart cannot establish a delta even with larger aggregate totals.
        for replacement in [second.replace('wcid=4', 'wcid=14'),
                            second.replace('00:01 ', '00:04 '),
                            second.replace('woe_vport=17', 'woe_vport=20'),
                            second.replace('sta_hw=5', 'sta_hw=1'),
                            second.replace('polls=120', 'polls=1')]:
            self.write(tx, first)
            self.write('next', replacement)
            mlo = self.status()['wifi']['peers']['mlo']
            self.assertIsNone(mlo['hw_delta'])
            self.assertIsNone(mlo['host_delta'])

    def test_woe_peer_missing_or_legacy(self):
        tx = 'sys/kernel/debug/ieee80211/phy0/mt76/woe_tx'
        header = 'polls=5 deferred=1\n'
        legacy = '02:00:00:00:00:01 wcid=2 band=1 sta_hw=42 sta_host=1'
        peer = legacy + ' peer_mlo=0 valid_links=2 link_valid=1 link_id=1 woe_vport=20\n'
        for sample in ['', header + legacy + '\n', header + peer + peer, header + peer.rstrip(),
                       header + peer.replace('link_id=1', 'link_id=0'),
                       header + peer.replace('sta_hw=42', 'sta_hw=bad'),
                       header + peer.replace('woe_vport=20', 'woe_vport=70')]:
            self.write(tx, sample)
            self.assertNotIn('peers', self.status()['wifi'])
        self.write(tx, header)
        self.assertEqual(self.status()['wifi']['peers']['mlo']['seen'], 0)
        self.write(tx.replace('phy0', 'phy1'), header)
        self.assertNotIn('peers', self.status()['wifi'])

    def test_failed_reload_and_invalid_settings(self):
        for cmd in ('set-offload', 'set-fullcone'):
            self.assertEqual(self.invoke(cmd, '0').returncode, 7)
            self.assertNotEqual(self.invoke(cmd).returncode, 0)
        for freq in ('1300000', '800000', 'bad'):
            self.assertNotEqual(self.invoke('set-cpufreq', 'performance', freq).returncode, 0)
        for bad_args in (('-',), ('-', '-', '-'), ('-', '688128', '1000000'),
                         ('-', '-', '1200000'), ('-', '1200000', '1300000')):
            self.assertNotEqual(self.invoke('set-cpufreq', *bad_args).returncode, 0)
        self.assertEqual((self.root / self.policy / 'scaling_governor').read_text(), 'schedutil\n')
        self.assertEqual(json.loads(self.invoke('set-cpufreq', 'performance', '500000').stdout),
                         dict(ok=True, governor='performance', min_khz=500000, max_khz=500000))
        # Raising both bounds past previous max (500000 -> 688128..1200000) writes max before min.
        self.assertEqual(json.loads(self.invoke('set-cpufreq', 'schedutil', '1200000', '688128').stdout),
                         dict(ok=True, governor='schedutil', min_khz=688128, max_khz=1200000))
        # Lowering both bounds below previous min (688128..1200000 -> 500000..500000) writes min before max.
        self.assertEqual(json.loads(self.invoke('set-cpufreq', '-', '500000', '500000').stdout),
                         dict(ok=True, governor='schedutil', min_khz=500000, max_khz=500000))

    def test_native_cpu_persistence(self):
        self.write('cpufreq.@cpufreq[0].governor', 'performance\n')
        self.assertEqual(self.invoke('set-cpufreq', '-', '1200000', '688128').returncode, 0)
        sys = self.status()['system']
        self.assertEqual(sys['cpu_gov'], 'schedutil')
        self.assertEqual(sys['cpu_saved_gov'], 'performance')
        self.assertEqual(sys['cpu_saved_min'], '688128')
        self.assertEqual(sys['cpu_saved_max'], '1200000')
        self.assertEqual((sys['cpu_min_khz'], sys['cpu_max_khz']), (688128, 1200000))
        # Min-only update preserves saved governor and maxfreq.
        self.assertEqual(self.invoke('set-cpufreq', '-', '-', '500000').returncode, 0)
        sys = self.status()['system']
        self.assertEqual((sys['cpu_saved_gov'], sys['cpu_saved_min'], sys['cpu_saved_max']),
                         ('performance', '500000', '1200000'))
        self.write('dirty', '')
        self.assertNotEqual(self.invoke('set-cpufreq', 'performance').returncode, 0)
        self.assertNotEqual(self.invoke('set-offload', '1').returncode, 0)
        self.assertFalse((self.root / 'firewall.@defaults[0].flow_offloading').exists())
        self.write('uci', '#!/bin/sh\nexit 1\n', True)
        self.assertNotEqual(self.invoke('set-cpufreq', 'performance').returncode, 0)
        self.assertFalse(self.status()['system']['cpu_configurable'])
        self.assertEqual((self.root / self.policy / 'scaling_governor').read_text(), 'schedutil\n')

    def test_tcp_persistence(self):
        self.write('sysctl', '''#!/bin/sh
case "$2" in
    net.ipv4.tcp_available_congestion_control) echo "reno cubic" ;;
    net.ipv4.tcp_congestion_control) cat tcp ;;
    net.ipv4.tcp_congestion_control=*) echo "${2#*=}" > tcp ;;
    *) exit 1 ;;
esac
''', True)
        self.write('tcp', 'cubic\n')
        self.assertNotEqual(self.invoke('set-tcp-cc', 'reno').returncode, 0)
        self.assertEqual((self.root / 'tcp').read_text(), 'cubic\n')
        self.write('etc/sysctl.d/95-g100s-opt.conf', '# unrelated\n')
        self.assertEqual(self.status()['offload']['tcp_available'], 'reno cubic')
        self.assertNotEqual(self.invoke('set-tcp-cc', 'bbr').returncode, 0)
        self.assertEqual(self.invoke('set-tcp-cc', 'reno').returncode, 0)
        cfg = (self.root / 'etc/sysctl.d/95-g100s-opt.conf').read_text()
        self.assertIn('# unrelated', cfg)
        self.assertIn('net.ipv4.tcp_congestion_control=reno', cfg)

    def test_acl(self):
        acl = json.loads(next((PKG / 'root/usr/share/rpcd/acl.d').glob('*.json')).read_text())['luci-app-zte-sqm']
        self.assertIn('/usr/sbin/zte-npu-status status', acl['read']['file'])
        self.assertNotIn('/usr/sbin/zte-npu-status *', acl['write']['file'])
        self.assertIn('/usr/sbin/sqm-npu-ctl apply', acl['write']['file'])
        self.assertIn('commit', acl['write']['ubus']['uci'])
        self.assertEqual(set(acl['write']['ubus']['file']), {'exec'})
        self.assertTrue(all(cmd.endswith(' status') for cmd in acl['read']['file']))
        self.assertNotIn('/etc/init.d/sqm-npu *', acl['write']['file'])


if __name__ == '__main__':
    unittest.main()
