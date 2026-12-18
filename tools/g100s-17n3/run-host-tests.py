#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline host gates. Never open release directories, contact devices, or build firmware."""
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', GIT_OPTIONAL_LOCKS='0')
env.pop('ZWRT_OTA_TEST_RELEASE', None)


def changed_paths():
    # Works before commit as well as on the resulting feature branch.
    paths = set()
    for args in (['diff', '--name-only', '--diff-filter=ACMR', '-z', '302abdb480', '--'],
                 ['ls-files', '--others', '--exclude-standard', '-z']):
        files = subprocess.check_output(['git', *args], cwd=ROOT, env=env)
        paths.update(Path(os.fsdecode(p)) for p in files.split(b'\0') if p)
    return sorted(paths)


def main():
    failed = []
    ran = 0

    def run(*args):
        nonlocal ran
        cmd = [str(a) for a in args]
        print('$', shlex.join(cmd), flush=True)
        try:
            code = subprocess.run(cmd, cwd=ROOT, env=env).returncode
        except OSError as exc:
            print(exc, file=sys.stderr)
            code = 127
        ran += 1
        print('exit=', code, sep='', flush=True)
        if code:
            failed.append(shlex.join(cmd))

    py = (sys.executable, '-B')
    for suite in ('ota', 'release', 'pon', 'accel', 'fault-injection', 'dataplane',
                  'ksmbd', 'ui', 'woe', 'wifi7'):
        pattern = '*.py' if suite == 'wifi7' else 'test*.py'
        run(*py, '-m', 'unittest', 'discover', '-s', 'tests/' + suite, '-p', pattern, '-v')
    for path in ('pon/verify.py', 'dataplane/replay.py'):
        run(*py, 'tests/' + path)
    uci = shutil.which('uci')
    if not uci:
        uci = next((str(p) for p in ROOT.glob('staging_dir/host*/bin/uci')
                    if p.is_file() and os.access(p, os.X_OK)), None)
    if uci:
        run(*py, 'tests/wifi7/mlo.py', '--uci', uci)
    else:
        print('SKIP tests/wifi7/mlo.py: no offline host UCI; run --build-uci in CI')
    for path in ('home/test_zte_home.js', 'accel/test_home_apps.js', 'accel/pon_runtime.js',
                 'accel/test_view.js', 'pon/pages.cjs', 'pon/olt_ui.cjs',
                 'ui/test_global_theme.js', 'wifi7/ui.js', 'wifi7/roam_ui.js'):
        run('node', 'tests/' + path)
    run('clang', '-std=c11', '-fsyntax-only', '-x', 'c', 'package/zte/zte-pon-tools/src/zte_pon_shm.h')
    for rel in changed_paths():
        p = ROOT / rel
        if p.is_symlink() or not p.is_file():
            continue
        with p.open('rb') as f:
            first = f.readline(256)
        path = rel.as_posix()
        if re.search(br'^#!.*\bbash\b', first):
            run('bash', '-n', rel)
        elif (re.search(br'^#!.*\bsh\b', first) or p.suffix in ('.sh', '.init')
              or any(s in path for s in ('/lib/upgrade/', '/lib/preinit/', '/etc/hotplug.d/',
                                         '/etc/init.d/', '/etc/uci-defaults/'))):
            run('sh', '-n', rel)
    run('git', 'diff', '--check', '302abdb480', '--')
    print(f'Host checks: {ran} commands, {len(failed)} failed', flush=True)
    for item in failed:
        print('FAILED:', item)
    return int(bool(failed))


if __name__ == '__main__':
    raise SystemExit(main())
