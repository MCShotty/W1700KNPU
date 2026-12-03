#!/usr/bin/env python3
"""Verify cumulative patches using temporary Git indexes, without source edits."""
import hashlib
import argparse
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
from source_component_headers import verify_header_closure

ROOT = Path(__file__).resolve().parents[2]
lock = json.loads((ROOT / 'firmware/source-lock.json').read_text())
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--source', type=Path, default=ROOT / lock['build_directory'],
                    help='OpenWrt worktree providing the locked Git objects')
parser.add_argument('--output', type=Path, default=ROOT / 'docs/migration/source-export-verification.json')
args = parser.parse_args()
SOURCE = args.source.resolve()


def index_modes(repo, paths, env=None):
    rows = subprocess.check_output(['git', '-C', repo, '--literal-pathspecs', 'ls-files',
                                    '--stage', '-z', '--', *paths], env=env)
    modes = {}
    for row in filter(None, rows.split(b'\0')):
        meta, path = row.split(b'\t', 1)
        mode, _, stage = meta.split()
        if stage != b'0':
            raise RuntimeError(f'Unmerged export path: {os.fsdecode(path)}')
        modes[os.fsdecode(path)] = int(mode, 8)
    return modes


project_modes = index_modes(ROOT, ['firmware/overlay']) if (ROOT / '.git').exists() else None
components = {(row['tree'], row['destination']): row for row in lock.get('component_sources', [])}
verify_header_closure(ROOT, lock.get('component_sources', []))
results = []
for label, source in [('openwrt', SOURCE), ('luci', SOURCE / 'feeds/luci')]:
    with tempfile.TemporaryDirectory(prefix='export-check-', dir=ROOT / '.migration') as tmp:
        # Applying to a temporary index still writes blobs unless the object store is private too.
        objects = Path(tmp) / 'objects'
        objects.mkdir()
        original = subprocess.check_output(['git', '-C', source, 'rev-parse', '--path-format=absolute',
                                            '--git-path', 'objects'], text=True).rstrip('\n')
        alternates = os.pathsep.join(filter(None, [original, os.getenv('GIT_ALTERNATE_OBJECT_DIRECTORIES')]))
        env = dict(os.environ, GIT_INDEX_FILE=str(Path(tmp) / 'index'),
                   GIT_OBJECT_DIRECTORY=str(objects), GIT_ALTERNATE_OBJECT_DIRECTORIES=alternates)
        def git(*args):
            return subprocess.check_output(['git', '-C', str(source), *args], env=env)
        git('read-tree', lock[label]['base'])
        git('apply', '--cached', str(ROOT / 'firmware/patches' / f'{label}.patch'))
        patched_modes = index_modes(source, [e['path'] for e in lock[label]['changed_files']], env)
        for entry in lock[label]['changed_files']:
            name = entry['path']
            mode = int(entry['mode'], 8)
            extra = ROOT / 'firmware/overlay' / label / name
            component = components.get((label, name))
            if component:
                if component['sha256'] != entry['sha256'] or int(component['mode'], 8) != mode:
                    raise RuntimeError(f'Component metadata mismatch: {label}/{name}')
                extra = ROOT / component['source']
                if extra.is_symlink() or not extra.is_file():
                    raise RuntimeError(f'Missing or nonregular component: {label}/{name}')
                data = extra.read_bytes()
            elif extra.is_symlink():
                raise RuntimeError(f'Nonregular overlay: {label}/{name}')
            elif extra.is_file():
                # Git represents the owner execute bit, not working-copy umask differences.
                observed = 0o755 if extra.stat().st_mode & stat.S_IXUSR else 0o644
                name_in_project = extra.relative_to(ROOT).as_posix()
                if observed != mode or (project_modes is not None and
                                        project_modes.get(name_in_project) != (stat.S_IFREG | mode)):
                    raise RuntimeError(f'Overlay mode mismatch: {label}/{name}')
                data = extra.read_bytes()
            else:
                if patched_modes.get(name) != (stat.S_IFREG | mode):
                    raise RuntimeError(f'Patched mode mismatch: {label}/{name}')
                data = git('show', ':' + name)
            if hashlib.sha256(data).hexdigest() != entry['sha256']:
                raise RuntimeError(f'Export mismatch: {label}/{name}')
        results.append({'component': label, 'base': lock[label]['base'],
                        'tracked_patched_tree': git('write-tree').decode().strip(),
                        'changed_files_verified': len(lock[label]['changed_files']), 'passed': True})
path = args.output.resolve()
if not path.is_relative_to(ROOT):
    raise RuntimeError('Verification report must remain in the canonical workspace')
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(json.dumps(results, indent=2) + '\n')
print(json.dumps(results, indent=2))
