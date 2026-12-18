"""Run the actual MRU helper against disposable sysfs and module config files."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / 'package/zte/luci-app-zte-sqm/root/usr/sbin/zte-mru'
WIFI_MESH_96 = ROOT / 'target/linux/zte/zx279133/base-files/etc/uci-defaults/96-g100s-wifi-mesh'

MRU_PREINIT = WIFI_MESH_96.parents[2] / 'lib/preinit/91_zte_mru'


class MruTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        root = Path(d.name)
        self.node = root / "phy0/mt76/zte_mru"
        self.node.parent.mkdir(parents=True)
        self.node.write_text('2\n')
        self.config = root / 'mt7996e'
        self.config.write_text('# retain\nmt7996e zte_woe_en=1 zte_woe_poll_ms=10 # keep\n')
        self.exe = root / 'zte-mru'
        source = HELPER.read_text().replace('/sys/kernel/debug/ieee80211', str(root)).replace('/etc/modules.d/mt7996e',str(self.config)).replace('/var/lock/zte-mru.lock',str(root/'lock')).replace('/etc/.zte-mru.',str(root/'temp.'))
        self.exe.write_text(source)
    def call(self,*args,ok=True):
        proc=subprocess.run(['sh',str(self.exe),*args],capture_output=True,text=True)
        data=json.loads(proc.stdout)
        self.assertEqual(proc.returncode==0,ok)
        self.assertEqual(data['ok'],ok)
        return data.get('mru',data)
    def test_two_directions_and_other_params(self):
        self.assertIsNone(self.call('status')['active'])
        for request in ('1','0','0','1'):
            d=self.call('set',request)
            self.assertEqual(d['active'],request=='1')
            self.assertFalse(d['pending'])
            self.assertEqual(self.config.read_text(), '# retain\nmt7996e zte_mru='+request+' zte_woe_en=1 zte_woe_poll_ms=10 # keep\n')
    def test_no_bss_and_missing_driver(self):
        self.node.write_text('3\n')
        self.assertFalse(self.call('status')['supported'])
        self.call('set','1',ok=False)
        self.node.unlink()
        self.assertFalse(self.call('status')['supported'])
        self.call('set','1',ok=False)
    def test_bad_config_and_input(self):
        self.call('set','-1',ok=False)
        self.call('set','1','0',ok=False)
        self.config.write_text('mt7996e zte_mru=1 zte_mru=0\n')
        self.assertFalse(self.call('status')['supported'])
        self.call('set','1',ok=False)
        self.assertEqual(self.node.read_text(),'2\n')
    def test_ack_mismatch(self):
        self.config.write_text('mt7996e zte_mru=1\n')
        self.node.write_text('0\n')
        d=self.call('status')
        self.assertTrue(d['pending'])
        self.assertTrue(d['configured'])
        self.assertFalse(d['active'])


class MruUpgradeMigrationTest(unittest.TestCase):
    """Verify one-time sysupgrade migration of /etc/modules.d/mt7996e in 96-g100s-wifi-mesh."""

    def _run_96(self, modconf_text, uci_kv=None, board='g100s-17n3', symlink=False,
                restore=None):
        d = tempfile.TemporaryDirectory(prefix='mru-mig-')
        self.addCleanup(d.cleanup)
        root = Path(d.name)
        for sub in ('etc/config', 'etc/modules.d', 'proc/device-tree', 'tmp/.uci', 'bin'):
            (root / sub).mkdir(parents=True, exist_ok=True)
        (root / 'proc/device-tree/compatible').write_bytes(
            f'zte,{board}\0zte,zx279133\0'.encode('utf-8')
        )

        modconf = root / 'etc/modules.d/mt7996e'
        if symlink:
            target = root / 'etc/modules.d/mt7996e.real'
            target.write_text(modconf_text, encoding='utf-8')
            modconf.symlink_to(target)
        elif modconf_text is not None:
            modconf.write_text(modconf_text, encoding='utf-8')

        state = root / 'uci_state.txt'
        kv = dict(uci_kv or {})
        kv.setdefault('system.@system[0].g100s_wifi_mesh_init', '1')
        kv.setdefault('system.@system[0].g100s_wifi_lowlat_v213', '1')
        state.write_text(
            ''.join(f'{k}={v}\n' for k, v in kv.items()),
            encoding='utf-8',
        )

        uci_bin = root / 'bin/uci'
        uci_bin.write_text(
            f"""#!/bin/sh
[ "$1" = "-q" ] && shift
STATE="{state}"
case "$1" in
    show)
        grep "^$2\\." "$STATE" 2>/dev/null || true
        ;;
    get)
        awk -F= -v k="$2" '$1==k {{val=substr($0, length(k)+2)}} END {{if (val!="") print val}}' "$STATE"
        ;;
    set)
        key="${{2%%=*}}"
        val="${{2#*=}}"
        awk -F= -v k="$key" '$1!=k' "$STATE" > "$STATE.tmp"
        printf '%s=%s\\n' "$key" "$val" >> "$STATE.tmp"
        mv "$STATE.tmp" "$STATE"
        ;;
    commit)
        exit 0
        ;;
esac
""",
            encoding='utf-8',
        )
        uci_bin.chmod(0o755)

        script = WIFI_MESH_96.read_text(encoding='utf-8')
        for prefix in ('/etc/', '/rom/', '/sys/', '/proc/', '/sbin/', '/tmp/'):
            script = script.replace(prefix, './' + prefix[1:])
        env = dict(os.environ, PATH=f"{root / 'bin'}:{os.environ['PATH']}")

        if restore is not None:
            defaults = root / 'etc/uci-defaults' / WIFI_MESH_96.name
            defaults.parent.mkdir()
            defaults.write_text(script)
            (root / 'tmp/zwrt-config-restored').write_text(restore + '\n')
            hook = MRU_PREINIT.read_text().replace('/etc/', './etc/').replace('/tmp/', './tmp/')
            # Run the registered hook before the regular uci-defaults pass.
            hook = 'boot_hook_add() { [ "$1" = preinit_main ] && "$2"; }\n' + hook
            subprocess.run(['sh', '-c', hook], cwd=root, env=env, check=True, timeout=8)
            self.assertEqual(state.read_text().splitlines(), [f'{k}={v}' for k, v in kv.items()])
            self.at_load = modconf.read_text()

        def execute():
            subprocess.run(['sh', '-c', script], cwd=root, env=env, check=True, timeout=8)
            out_kv = {}
            for ln in state.read_text(encoding='utf-8').splitlines():
                if '=' in ln:
                    k, v = ln.split('=', 1)
                    out_kv[k] = v
            content = modconf.read_text(encoding='utf-8') if modconf.exists() else None
            return content, out_kv

        first_content, first_kv = execute()
        return first_content, first_kv, execute, modconf

    def test_module_policy_is_ready_before_kmodloader(self):
        old = '# zte_mru=0\nmt7996e zte_woe_en=1 # zte_mru=0\n'
        migrated = old.replace('en=1 #', 'en=1 zte_mru=1 #')
        marker = 'system.@system[0].g100s_mt7996e_mru_init'
        for board in ('g100s-17n3', 'g100p-17n3-256m'):
            for original, prior, expected in (
                (old, {}, migrated), (old, {marker: '1'}, old),
                ('mt7996e zte_mru=0\n', {}, 'mt7996e zte_mru=0\n'),
                ('mt7996e zte_mru=1\n', {}, 'mt7996e zte_mru=1\n'),
            ):
                with self.subTest(board=board, config=original, prior=prior):
                    content, state, _, _ = self._run_96(original, prior, board, restore='ok')
                    self.assertEqual(self.at_load, expected)
                    self.assertEqual(content, expected)
                    self.assertEqual(state.get(marker), '1')
        self._run_96(old, restore='failed')
        self.assertEqual(self.at_load, old)

    def test_sysupgrade_without_zte_mru_appends_mru_1_even_when_mesh_init_done(self):
        orig = 'mt7996e zte_woe_en=1 zte_mld5_direct=1 zte_mld5_all=1 zte_mld5_mlo=1 zte_mld2=1\n'
        content, kv, execute, modconf = self._run_96(
            orig,
            uci_kv={'system.@system[0].g100s_wifi_mesh_init': '1'},
        )
        self.assertEqual(
            content,
            'mt7996e zte_woe_en=1 zte_mld5_direct=1 zte_mld5_all=1 zte_mld5_mlo=1 zte_mld2=1 zte_mru=1\n',
        )
        self.assertEqual(kv.get('system.@system[0].g100s_mt7996e_mru_init'), '1')

        # Second run is strictly idempotent even if user later disables or removes zte_mru
        modconf.write_text('mt7996e zte_woe_en=1 zte_mru=0\n', encoding='utf-8')
        content2, kv2 = execute()
        self.assertEqual(content2, 'mt7996e zte_woe_en=1 zte_mru=0\n')
        self.assertEqual(kv2.get('system.@system[0].g100s_mt7996e_mru_init'), '1')

        modconf.write_text('mt7996e zte_woe_en=1\n', encoding='utf-8')
        content3, _ = execute()
        self.assertEqual(content3, 'mt7996e zte_woe_en=1\n')

    def test_preserves_inline_comments_and_parses_cleanly_with_zte_mru(self):
        orig = '# retain\nmt7996e zte_woe_en=1 zte_woe_poll_ms=10 # keep\n'
        content, kv, _, _ = self._run_96(
            orig,
            uci_kv={'system.@system[0].g100s_wifi_mesh_init': '1'},
        )
        self.assertEqual(
            content,
            '# retain\nmt7996e zte_woe_en=1 zte_woe_poll_ms=10 zte_mru=1 # keep\n',
        )
        self.assertEqual(kv.get('system.@system[0].g100s_mt7996e_mru_init'), '1')

        # Confirm zte-mru parses the migrated file as policy=1 / configured=True
        with tempfile.TemporaryDirectory(prefix='mru-chk-') as tmp:
            root = Path(tmp)
            node = root / 'phy0/mt76/zte_mru'
            node.parent.mkdir(parents=True)
            node.write_text('1\n', encoding='utf-8')
            conf = root / 'mt7996e'
            conf.write_text(content, encoding='utf-8')
            exe = root / 'zte-mru'
            exe.write_text(
                HELPER.read_text(encoding='utf-8')
                .replace('/sys/kernel/debug/ieee80211', str(root))
                .replace('/etc/modules.d/mt7996e', str(conf))
                .replace('/var/lock/zte-mru.lock', str(root / 'lock'))
                .replace('/etc/.zte-mru.', str(root / 'temp.')),
                encoding='utf-8',
            )
            proc = subprocess.run(['sh', str(exe), 'status'], capture_output=True, text=True, check=True)
            data = json.loads(proc.stdout)['mru']
            self.assertTrue(data['supported'])
            self.assertTrue(data['configured'])
            self.assertEqual(data['policy'], '1')
            self.assertFalse(data['pending'])

    def test_existing_zte_mru_0_or_1_never_overwritten(self):
        for existing in (
            'mt7996e zte_woe_en=1 zte_mru=0\n',
            'mt7996e zte_mru=0 zte_woe_en=1\n',
            'mt7996e zte_woe_en=1 zte_mru=1\n',
        ):
            content, kv, _, _ = self._run_96(
                existing,
                uci_kv={'system.@system[0].g100s_wifi_mesh_init': '1'},
            )
            self.assertEqual(content, existing)
            self.assertEqual(kv.get('system.@system[0].g100s_mt7996e_mru_init'), '1')

    def test_bare_mt7996e_and_guard_non_g100_or_symlink(self):
        content, kv, _, _ = self._run_96(
            'mt7996e\n',
            uci_kv={'system.@system[0].g100s_wifi_mesh_init': '1'},
            board='g100p-17n3-256m',
        )
        self.assertEqual(content, 'mt7996e zte_mru=1\n')
        self.assertEqual(kv.get('system.@system[0].g100s_mt7996e_mru_init'), '1')

        # Non-G100 board leaves file untouched
        other_content, other_kv, _, _ = self._run_96('mt7996e\n', board='other-board')
        self.assertEqual(other_content, 'mt7996e\n')
        self.assertNotIn('system.@system[0].g100s_mt7996e_mru_init', other_kv)

        # Symlink /etc/modules.d/mt7996e is never overwritten
        sym_content, sym_kv, _, _ = self._run_96(
            'mt7996e\n',
            uci_kv={'system.@system[0].g100s_wifi_mesh_init': '1'},
            symlink=True,
        )
        self.assertEqual(sym_content, 'mt7996e\n')
        self.assertNotIn('system.@system[0].g100s_mt7996e_mru_init', sym_kv)


if __name__ == '__main__':
    unittest.main()
