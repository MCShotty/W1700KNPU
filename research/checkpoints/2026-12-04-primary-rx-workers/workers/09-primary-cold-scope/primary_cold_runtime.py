"""Shared CLI/sandbox mechanics; neither selects a firmware pair nor accepts a receipt."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

from primary_cold_checks import BOOT_SCRIPT, STAGE, canonical, need


def stage_boot_module(root):
    spec = importlib.util.spec_from_file_location('_primary_cold_stage_boot', root / BOOT_SCRIPT)
    need(spec is not None and spec.loader is not None, 'Missing checkpoint stage_boot.py')
    boot = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(boot)
    return boot


def sandbox_run(root, script, *, label, marker, schema, scope, extra_paths=(), required=()):
    """Use the limits and namespaces of the checkpoint's stage_boot.run."""
    root = Path(root).resolve(strict=True)
    stage_dir, script = root / STAGE, Path(script).resolve(strict=True)
    python = Path(sys.executable).absolute()
    need(not any(p.is_relative_to('/tmp') for p in
                 (root, script, stage_dir.resolve(), python, python.resolve(),
                  *((root / p).resolve() for p in extra_paths))),
         'Keep the checkout, launcher, build modules and interpreter outside sandboxed /tmp')
    need(all((root / p).is_file() for p in (BOOT_SCRIPT, *required)), 'Missing cold replay checkpoint')
    ck = STAGE.parent
    reader = ck / '2026-12-04-rx-reader'
    paths = [stage_dir] + [root / p for p in (
        *extra_paths, reader / 'workers/09-reader-reset', reader, ck / '2026-12-04-rx-staging-ingress',
        ck / '2026-12-04-rx-delivery', 'tools', 'tests', 'tests/npu', '.local/npu-reset/python-lib',
    )]
    cmd = ['systemd-run', '--user', '--wait', '--pipe', '--collect',
           f'--unit=w1700k-{label}-{os.getpid()}', '-p', 'Nice=19', '-p', 'CPUQuota=100%',
           '-p', 'MemoryMax=384M', '-p', 'MemorySwapMax=0', '-p', 'RuntimeMaxSec=1050',
           '--working-directory=' + str(root), 'taskset', '-c', str(min(os.sched_getaffinity(0))),
           'bwrap', '--unshare-user', '--unshare-pid', '--unshare-net', '--unshare-uts', '--unshare-ipc',
           '--die-with-parent', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc',
           '--size', str(112 << 20), '--tmpfs', '/tmp', '--chdir', str(root), '/usr/bin/env', '-i',
           'HOME=/tmp', 'LC_ALL=C', 'PATH=/usr/local/bin:/usr/bin:/bin',
           'PYTHONPATH=' + os.pathsep.join(map(str, paths)), 'NPU_EMULATION_TIMEOUT_US=120000000',
           str(python), '-B', str(script), '--root', str(root), '--inner']
    child = subprocess.run(cmd, capture_output=True, text=True, timeout=1070)
    need(child.returncode == 0, f'{label} failed: ' + child.stderr[-5000:])
    rows = [line[len(marker):] for line in child.stdout.splitlines() if line.startswith(marker)]
    need(len(rows) == 1, f'No unique {label} result')
    row = json.loads(rows[0])
    need(row['schema'] == schema and row['scope'] == scope, 'Wrong child result type')
    return row


def receipt_cli(description, run, inner, compare, marker):
    cli = argparse.ArgumentParser(description=description)
    cli.add_argument('--root', type=Path, required=True)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument('--write', type=Path, metavar='NEW', help='create a new private receipt')
    mode.add_argument('--compare', type=Path, metavar='SAVED', help='rerun and require exact receipt bytes')
    mode.add_argument('--inner', action='store_true', help=argparse.SUPPRESS)
    args = cli.parse_args()
    root = args.root.resolve(strict=True)
    if args.inner:
        print(marker + json.dumps(inner(root), sort_keys=True, allow_nan=False))
        return
    if args.write:
        need(not args.write.exists() and not args.write.is_symlink(), 'Write needs a new receipt path')
    saved = args.compare.read_bytes() if args.compare else None
    fresh = run(root)
    if saved is not None:
        compare(saved, fresh)
    raw = canonical(fresh)
    if args.write:
        with args.write.open('xb') as f:
            f.write(raw)
    sys.stdout.buffer.write(raw)
