# SPDX-License-Identifier: GPL-2.0-only
"""Compile all G100 device trees and inspect their merged cooling policy.

Use LINUX_DIR for upstream dt-bindings. Without a Linux tree, fixtures supply
only unrelated generic IRQ/GPIO/button/LED constants; vendor clock/reset
headers, OPPs, CPUs, PVT and thermal policy are always the repository sources.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
ZTE = ROOT / 'target/linux/zte'
DTS = ZTE / 'files/arch/arm64/boot/dts/zte'
G100 = ('zx279133-zte-g100s-17n3.dts', 'zx279133-zte-g100p-17n3-256m.dts',
        'zx279133-zte-g100p-17n6.dts')
GENERIC = {
    'input/input.h': '#define KEY_RESTART 408\n#define KEY_RFKILL 247',
    'leds/common.h': '#define LED_COLOR_ID_GREEN 2\n#define LED_COLOR_ID_RED 1\n' +
        '\n'.join(f'#define LED_FUNCTION_{n} "{n.lower()}"' for n in
                  'ALARM FAULT LAN POWER STATUS USB WAN WLAN'.split()),
    'gpio/gpio.h': '#define GPIO_ACTIVE_LOW 1\n#define GPIO_ACTIVE_HIGH 0\n#define GPIO_OPEN_DRAIN 6',
    'interrupt-controller/arm-gic.h': '''
#define GIC_PPI 1
#define GIC_SPI 0
#define GIC_CPU_MASK_SIMPLE(n) (((1 << (n)) - 1) << 8)
#define IRQ_TYPE_LEVEL_HIGH 4
#define IRQ_TYPE_LEVEL_LOW 8
#define IRQ_TYPE_EDGE_RISING 1
''',
}


def bindings(root):
    kernel = os.environ.get('LINUX_DIR')
    if kernel:
        return Path(kernel) / 'include'
    for name, text in GENERIC.items():
        path = root / 'dt-bindings' / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + '\n')
    clk = (ZTE / 'patches-7.3/100-clk-zx279133.patch').read_text()
    for domain in ('clock', 'reset'):
        for hw in ('lsp', 'topcrm'):
            name = f'dt-bindings/{domain}/zte,zx279133-{hw}.h'
            hunk = clk.split('+++ b/include/' + name + '\n', 1)[1].split('\n--- ', 1)[0]
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(''.join(line[1:] + '\n' for line in hunk.splitlines() if line.startswith('+')))
    return root


class ThermalPolicy(unittest.TestCase):
    def test_board_scope_and_kconfig(self):
        owners = [p.name for p in DTS.glob('*.dts*')
                  if '#include "zx279133-zte-g100-thermal.dtsi"' in p.read_text()]
        self.assertEqual(owners, [G100[0]])
        self.assertIn('#include "' + G100[0] + '"', (DTS / G100[1]).read_text())
        config = (ZTE / 'zx279133/config-7.3').read_text().splitlines()
        for symbol in ('CPU_THERMAL', 'CPU_FREQ_THERMAL', 'CPUFREQ_DT', 'THERMAL',
                       'THERMAL_OF', 'THERMAL_DEFAULT_GOV_STEP_WISE', 'SENSORS_ZX279133_PVT'):
            self.assertIn('CONFIG_' + symbol + '=y', config)

    @unittest.skipUnless(all(shutil.which(tool) for tool in ['clang', 'dtc', 'fdtget']),
                         'Requires clang, dtc and fdtget')
    def test_compiled_sensor_opp_and_map_phandles(self):
        with tempfile.TemporaryDirectory() as tmp:
            include = bindings(Path(tmp))
            out = Path(tmp) / 'board.dtb'
            for name in G100:
                with self.subTest(name=name):
                    src = subprocess.check_output(['clang', '-E', '-x', 'assembler-with-cpp',
                        '-nostdinc', '-undef', '-P', '-D__DTS__', '-I', include, DTS / name])
                    p = subprocess.run(['dtc', '-q', '-I', 'dts', '-O', 'dtb', '-o', out, '-'],
                                       input=src, capture_output=True)
                    if p.returncode:
                        reason = p.stderr.decode()
                        line = re.search(r'(?:<stdin>|-):(\d+)', reason)
                        if line:
                            reason += '\n' + src.decode().splitlines()[int(line[1]) - 1]
                        self.fail(reason)
                    def get(node, key, fmt='u'):
                        return subprocess.check_output(['fdtget', '-t', fmt, out, node, key],
                                                       text=True).strip()
                    def nodes(node):
                        return subprocess.check_output(['fdtget', '-l', out, node], text=True).split()
                    opp = '/opp-table-cpu'
                    zone = '/thermal-zones/soc-thermal'
                    self.assertEqual(nodes('/thermal-zones').count('soc-thermal'), 1)
                    self.assertEqual(get(zone, 'polling-delay'), '2000')
                    self.assertEqual(get(zone, 'polling-delay-passive'), '1000')
                    sensor = '/soc/temperature-sensor@10e70000'
                    self.assertEqual(get(sensor, 'status', 's'), 'okay')
                    self.assertEqual(get(zone, 'thermal-sensors'), get(sensor, 'phandle'))
                    cpu = '/cpus/cpu@0'
                    for n in (cpu, '/cpus/cpu@1'):
                        self.assertEqual(get(n, '#cooling-cells'), '2')
                        self.assertEqual(get(n, 'operating-points-v2'), get(opp, 'phandle'))
                    states = []
                    for name in nodes(opp):
                        path = opp + '/' + name
                        if name in ('opp-1300000000', 'opp-1400000000'):
                            self.assertEqual(get(path, 'status', 's'), 'disabled')
                        else:
                            states.append(int(get(path, 'opp-hz').split()[1]))
                    self.assertEqual(sorted(states, reverse=True),
                                     [1200000000, 1100000000, 1000000000, 900000000, 688128000, 500000000])
                    for idx, (trip, temp, hyst, limits) in enumerate([
                        ('warm', 75000, 5000, '1 1'), ('hot', 82000, 6000, '3 3'),
                        ('very-hot', 88000, 8000, '4 5'), ('critical', 100000, 0, None)]):
                        node = f'{zone}/trips/{trip}'
                        self.assertEqual(get(node, 'type', 's'), 'passive' if limits else 'critical')
                        self.assertEqual(get(node, 'temperature'), str(temp))
                        self.assertEqual(get(node, 'hysteresis'), str(hyst))
                        if limits:
                            mapping = f'{zone}/cooling-maps/map{idx}'
                            self.assertEqual(get(mapping, 'trip'), get(node, 'phandle'))
                            self.assertEqual(get(mapping, 'cooling-device'), get(cpu, 'phandle') + ' ' + limits)
