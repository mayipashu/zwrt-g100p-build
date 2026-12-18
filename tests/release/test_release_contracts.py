# SPDX-License-Identifier: GPL-2.0-only
"""Source, build and release identity invariants. Does not read a developer's private keys."""
import base64
import importlib.util
import os
from pathlib import Path
import runpy
import struct
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / 'tools/g100s-17n3'
RUST = ROOT / 'package/zte/zte-rs'
VERIFY = runpy.run_path(str(TOOLS / 'verify-dual-images.py'))


class Contract(unittest.TestCase):
    def test_three_board_release_contract(self):
        expected = {'zte,g100s-17n3': '2.0', 'zte,g100p-17n3-256m': '1.0', 'zte,g100p-17n6': '2.0'}
        self.assertEqual(VERIFY['ota_signing']()['LAYOUTS'], expected)
        self.assertEqual({k.replace('_', ','): v[0] for k, v in VERIFY['BOARDS'].items()}, expected)
        self.assertEqual(VERIFY['RELEASE_STEMS'], {
            'zte_g100s-17n3': 'G100SP-17N3-512M',
            'zte_g100p-17n3-256m': 'G100SP-17N3-256M',
            'zte_g100p-17n6': 'G100SP-17N6-512M',
        })
        profiles = (ROOT / 'target/linux/zte/image/pon-onus.mk').read_text()
        stage = (TOOLS / 'stage-dual-release.sh').read_text()
        rescue = (TOOLS / 'build-rescue-itb.sh').read_text()
        workflow = (ROOT / '.github/workflows/build-istoreos-g100s.yml').read_text()
        self.assertIn('=y$\' .config)" -eq 3', workflow)
        for board, compat in expected.items():
            device = board.replace(',', '_')
            with self.subTest(board=board):
                self.assertIn('TARGET_DEVICE_zte_zx279133_DEVICE_' + device, workflow)
                self.assertIn(device, stage)
                self.assertIn(VERIFY['RELEASE_STEMS'][device], stage)
                self.assertIn('zx279133-' + board.replace(',', '-') + '-migrate.dtb', rescue)
                self.assertTrue((ROOT / 'configs' / (device[4:] + '-istoreos-25.12.defconfig')).is_file())
                for suffix in ('', '-migrate'):
                    profile = profiles.split('define Device/' + device + suffix + '\n')[1].split('endef')[0]
                    self.assertIn('DEVICE_COMPAT_VERSION := ' + compat, profile)
                    self.assertIn('KERNEL_SIZE := 15360k', profile)
                    self.assertIn('SUPPORTED_DEVICES += ' + board, profile)
                    for foreign in expected.keys() - {board}:
                        self.assertNotIn(foreign, profile)
        for marker in ('G100_VARIANT=17n6', 'SHA256SUMS-17n6.txt', 'g100p_17n6_migrate.py',
                       'g100p-17n6-migrate.sh" --check --dir'):
            self.assertIn(marker, stage)

    def test_public_key_is_mandatory_in_release_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / 'release-current.pub'
            for raw in (None, b'', b'not a key', b'untrusted comment: placeholder\n' +
                        base64.b64encode(b'Ed' + bytes(range(40))) + b'\n',
                        b'untrusted comment: invalid\n' + base64.b64encode(b'Ed' + bytes(40)) + b'\n'):
                if raw is not None:
                    pub.write_bytes(raw)
                with self.subTest(data=raw), self.assertRaises(ValueError):
                    VERIFY['source_public_key'](pub)

    def test_ota_build_and_sequence(self):
        etc = ROOT / 'target/linux/zte/zx279133/base-files/etc'
        self.assertEqual((etc / 'zwrt_version').read_text().strip(), VERIFY['VERSION'])
        self.assertEqual((VERIFY['VERSION'], VERIFY['SEQUENCE']), ('3.0.2', 302))
        build = 'cafe' * 10
        rom = {'etc/zwrt_sequence': (etc / 'zwrt_sequence').read_bytes(), 'etc/zwrt_build': build.encode()}
        check = VERIFY['check_ota_payload']
        self.assertEqual(check(rom.__getitem__, None, build), build)
        for name, data in (('etc/zwrt_build', b'1' * 40), ('etc/zwrt_build', b'0' * 40),
                           ('etc/zwrt_sequence', b'221')):
            with self.subTest(name=name), self.assertRaises(ValueError):
                check({**rom, name: data}.__getitem__, None, build)

    @unittest.skipUnless(os.environ.get('CI') or importlib.util.find_spec('nacl'),
                         'OTA key fixture requires PyNaCl')
    def test_ota_key_pin(self):
        from nacl.signing import SigningKey
        def key():
            return b'untrusted comment: generated in memory\n' + base64.b64encode(
                b'Ed' + bytes(range(8)) + bytes(SigningKey.generate().verify_key)) + b'\n'
        public, wrong = key(), key()
        build = 'cafe' * 10
        rom = {'etc/zwrt_sequence': b'302\n', 'etc/zwrt_build': build.encode(), VERIFY['OTA_KEY']: public}
        check = VERIFY['check_ota_payload']
        self.assertEqual(check(rom.__getitem__, public, build), build)
        with self.assertRaisesRegex(ValueError, 'Wrong OTA public key'):
            check({**rom, VERIFY['OTA_KEY']: wrong}.__getitem__, public, build)

    def test_production_graph_and_links(self):
        crates = {p.parent.name: tomllib.loads(p.read_text()) for p in (RUST / 'crates').glob('*/Cargo.toml')}
        lock = tomllib.loads((RUST / 'Cargo.lock').read_text())['package']
        self.assertEqual({p['name'] for p in lock}, set(crates))
        version = tomllib.loads((RUST / 'Cargo.toml').read_text())['workspace']['package']['version']
        self.assertEqual(version, '3.0.2')
        for row in lock:
            crate = crates[row['name']]
            ver = crate['package']['version']
            self.assertEqual(row['version'], version if isinstance(ver, dict) else ver)
            self.assertEqual(set(row.get('dependencies', [])), set(crate.get('dependencies', {})))
        features = crates['zte-core-bin']['features']
        self.assertEqual(features['default'], ['production'])
        self.assertEqual(features['production'], [])
        seen = set()
        def visit(name, stack):
            self.assertNotIn(name, stack)
            if name in seen:
                return
            seen.add(name)
            for target, dep in crates[name].get('dependencies', {}).items():
                if not dep.get('optional'):
                    visit(target, stack + [name])
        visit('zte-core-bin', [])
        self.assertTrue({'zte-ota', 'zwrt-olt', 'zte-pon-core', 'zte-sqm-ctl'} <= seen)
        self.assertFalse(any((n.startswith('zwrt-') and n != 'zwrt-olt')
                             or n in ('zte-agentd', 'zte-mcp') for n in seen))
        self.assertNotIn('zte-sqm-ctl', crates['zte-pon-core']['dependencies'])
        applets = [l.split() for l in (RUST / 'crates/zte-core-bin/applets.list').read_text().splitlines()
                   if l and not l.startswith('#')]
        self.assertEqual(len(applets), len({a[1] for a in applets}))
        prod = {n for f, n, _, _ in applets if f == 'production'}
        self.assertEqual(len(prod), 25)
        self.assertNotIn('init', prod)
        self.assertNotIn('zwrt-sysupgrade', prod)
        self.assertTrue({Path(p).name for p in VERIFY['CORE_LINKS'] + VERIFY['CORE_REL_LINKS']} <= prod)
        for f, name, entry, link in applets:
            self.assertIn(f, features)
            if link != '-':
                self.assertEqual(f, 'production')
            if f == 'production':
                self.assertIn(entry.split('::')[0].replace('_', '-'), seen)
        make = (ROOT / 'package/zte/zte-core/Makefile').read_text()
        self.assertIn('core_links', make)
        self.assertIn('--no-default-features --features production', make)

    def test_thermal_maps_are_not_just_thresholds(self):
        def cells(*vals):
            return struct.pack('>' + 'I' * len(vals), *vals)
        zone = '/thermal-zones/soc-thermal'
        nodes = {zone: {'thermal-sensors': cells(5), 'polling-delay': cells(2000),
                        'polling-delay-passive': cells(1000)},
                 '/soc/temperature-sensor@10e70000': {'phandle': cells(5)},
                 '/cpus/cpu@0': {'#cooling-cells': cells(2), 'phandle': cells(7)},
                 '/cpus/cpu@1': {'#cooling-cells': cells(2)}}
        for i, (name, temp, hyst, low, high) in enumerate((
                ('warm', 75000, 5000, 1, 1), ('hot', 82000, 6000, 3, 3),
                ('very-hot', 88000, 8000, 4, 5), ('critical', 100000, 0, 0, 0))):
            nodes[zone + '/trips/' + name] = {'temperature': cells(temp), 'hysteresis': cells(hyst),
                'type': b'passive\0' if low else b'critical\0', 'phandle': cells(i + 10)}
            if low:
                nodes[zone + f'/cooling-maps/map{i}'] = {
                    'trip': cells(i + 10), 'cooling-device': cells(7, low, high)}
        check = VERIFY['check_thermal']
        check(nodes)
        for node, prop in (('/trips/critical', 'temperature'), ('/cooling-maps/map0', 'trip'),
                           ('/cooling-maps/map2', 'cooling-device'), ('/trips/hot', 'hysteresis')):
            with self.subTest(node=node), self.assertRaises(ValueError):
                check({**nodes, zone + node: {**nodes[zone + node], prop: cells(0)}})

    def test_build_workflow_parity(self):
        name = 'build-istoreos-g100s.yml'
        workflow = (ROOT / '.github/workflows' / name).read_bytes()
        self.assertEqual(workflow, (TOOLS / ('github-workflow-' + name)).read_bytes())
        self.assertIn(b'--check-source-key', workflow)
        self.assertIn(b'prepare-ksmbd.py', workflow)
        self.assertIn(b'prepare-luci-theme.sh', workflow)
        self.assertIn(b'prepare-ttyd.sh', workflow)
        self.assertIn(b'--require-ota-pubkey', (TOOLS / 'stage-dual-release.sh').read_bytes())
        for config in (ROOT / 'configs').glob('g100*-istoreos-25.12.defconfig'):
            text = config.read_text()
            for pkg in ('btrfs-progs', 'kmod-fs-btrfs', 'luci-app-store', 'luci-theme-zwrt'):
                self.assertIn(f'CONFIG_PACKAGE_{pkg}=y', text)
            for forbidden_theme in ('luci-theme-argon', 'luci-theme-bootstrap',
                                    'luci-theme-design', 'luci-app-argon-config',
                                    'luci-i18n-argon-zh-cn', 'luci-i18n-argon-config-zh-cn'):
                self.assertNotIn(f'CONFIG_PACKAGE_{forbidden_theme}=y', text)
            for compat in ('libxtables', 'libip4tc', 'libip6tc', 'libiptext', 'libiptext6',
                           'libiptext-nft', 'xtables-nft', 'iptables-nft', 'ip6tables-nft',
                           'iptables-mod-extra', 'iptables-mod-conntrack-extra',
                           'iptables-mod-ipopt', 'iptables-mod-filter'):
                self.assertIn(f'CONFIG_PACKAGE_{compat}=m', text)
                self.assertNotIn(f'CONFIG_PACKAGE_{compat}=y', text)
            self.assertIn('CONFIG_VERSION_CODE="FerroOS-3.0.2"', text)
        base_files_mk = (ROOT / 'target/linux/zte/zx279133/base-files.mk').read_text()
        self.assertIn('Package/base-files/postinst', base_files_mk)
        self.assertIn('/targets\\/zte\\/zx279133\\//d', base_files_mk)
        self.assertIn('etc/apk/repositories.d/distfeeds.list', base_files_mk)
