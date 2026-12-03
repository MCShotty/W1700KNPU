"""Freeze a current owner replay and admit it under the existing resource limits."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PRE = HERE.parent / '2026-12-04-wm-stream'
sys.path.insert(0, str(HERE.parent / '2026-12-04-fwdl-retirement'))
from build import ROOT, old, space

AREA = ROOT / '.local/maintenance-disk-20261204/radio-ready-unwind'
BASE = AREA.parent / 'wm-stream'
PRIOR = '528ae3d2bbd7c8cb5f1dc713ad9f45d46647bcb4b4f5b6fbd7b696d8a2f323c4'


def launch(label, profile, diagnostic):
    old.need(re.fullmatch('[a-z][a-z0-9-]{0,24}', label) and AREA.resolve() == AREA, 'Invalid output')
    space()
    os.umask(0o077)
    old.need(old.sha(PRE / 'EVIDENCE.json') == PRIOR, 'Predecessor changed')
    prior = json.loads((PRE / 'EVIDENCE.json').read_bytes())['runs'][profile]
    base = BASE / prior['label']
    old.need(old.sha(base / 'inputs.json') == prior['frozen'], 'Wrong source manifest')
    old.need(old.sha(base / 'proof/wire.json') == prior['wire'], 'Wrong diagnostic transcript')
    pins = json.loads((base / 'inputs.json').read_bytes())
    for src in (HERE / 'launch.py', HERE / 'unwind.py', HERE / 'witness.py', PRE / 'EVIDENCE.json'):
        pins[str(src.relative_to(ROOT))] = old.sha(src)
    AREA.mkdir(exist_ok=True)
    out = AREA / label
    out.mkdir()
    frozen, proof = out / 'inputs', out / 'proof'
    frozen.mkdir()
    proof.mkdir()
    binds = []
    for name, pin in pins.items():
        src, dst = ROOT / name, frozen / pin
        old.need(src.resolve().is_relative_to(ROOT) and old.sha(src) == pin, 'Changed input: ' + name)
        if not dst.exists():
            dst.write_bytes(src.read_bytes())
            dst.chmod(0o444)
        old.need(old.sha(dst) == pin, 'Frozen input mismatch')
        binds += ['--ro-bind', dst, src]
    (out / 'inputs.json').write_text(json.dumps(pins, sort_keys=True, indent=2) + '\n')
    s = old.S
    logical = s / 'openwrt-upgrade-20261202'
    pair = s / 'dec03-r38728-cold-probe/pair-main-a/logical'
    orig = s / 'dec03-e5a5-audit/selected-world/current-pair-a/originals'
    py = ':'.join(str(ROOT / p) for p in ('tools', 'tests', 'tests/npu', '.local/npu-reset/python-lib'))
    args = ['--diagnostic', base / 'proof/wire.json'] if diagnostic else []
    subprocess.run(['systemd-run', '--user', '--wait', '--service-type=exec',
        '--unit=w1700k-tx4-joint-unwind-' + label, '-p', 'Nice=19', '-p', 'CPUQuota=100%',
        '-p', 'MemoryMax=192M', '-p', 'MemorySwapMax=0', '-p', 'RuntimeMaxSec=1500', '-p', 'UMask=0077',
        '-p', 'StandardOutput=file:' + str(out / 'run.log'), '-p', 'StandardError=inherit',
        '--working-directory=' + str(ROOT), '--setenv=WSL_DISTRO_NAME', '--setenv=WSL_INTEROP',
        '--setenv=PATH=/usr/bin:/bin:/mnt/c/Windows/System32/WindowsPowerShell/v1.0',
        'taskset', '-c', '1', '/usr/bin/python3', '-B', HERE.parent / '2026-12-03-tx4-stop-ownership/admit.py',
        'bwrap', '--unshare-all', '--die-with-parent', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc',
        '--tmpfs', '/tmp', '--ro-bind', pair, logical, '--ro-bind', orig, logical / 'official/extracted/lib/firmware/airoha',
        '--ro-bind', orig, ROOT / '.local/npu-quiescence/firmware', *binds, '--bind', proof, proof, '--chdir', ROOT,
        '/usr/bin/env', '-i', 'HOME=/tmp', 'PATH=/usr/bin:/bin', 'LC_ALL=C', 'PYTHONPATH=' + py,
        'NPU_EMULATION_TIMEOUT_US=120000000', '/usr/bin/python3', '-B', HERE / 'unwind.py', proof, profile, *args],
        check=True)
    result = json.loads((proof / 'result.json').read_bytes())
    old.need(result['mode'] == ('diagnostic-transcript' if diagnostic else 'native-reset')
             and result['response']['prefix'] == prior['trace'], 'Incomplete or different owner')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('label')
    p.add_argument('profile', choices=('chain', 'hold'))
    p.add_argument('--diagnostic', action='store_true')
    a = p.parse_args()
    launch(a.label, a.profile, a.diagnostic)
