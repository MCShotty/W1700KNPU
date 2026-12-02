"""Verify the five native APKs and solve the selected Wi-Fi dependencies without installing them."""
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory

import wifi_userspace as build
from link_radio import digest, get, path_under, read_pinned, require

RESULT = 'f14004ee3df586670137536f256d0710842bb8ab6262eb5c6467f06e4f23b465'


def check():
    stage = get(build.r.link.SCRATCH, build.r.STAGE)
    prior = get(stage, 'selected-userspace-d')
    record, _ = read_pinned(prior / 'result.json', RESULT)
    native = build.apk.selected_build(build.r.ROOT)
    _, host = build.apk.tools_for_build()
    tool = path_under(host, 'bin/apk')
    require(record['source_lock_sha256'] == digest(build.r.ROOT / 'firmware/source-lock.json') and
            record['sources'] == build.SOURCES and set(record['packages']) == {k for k, _, _ in build.RECIPES},
            'Source or package selection changed')
    with TemporaryDirectory(dir=stage) as tmp:
        work = Path(tmp)
        def call(*args, okay=True):
            run = build.apk.sandbox(native, work, [tool, '--no-network', '--allow-untrusted', *args])
            require((run.returncode == 0) == okay, str(args) + ': ' + run.stdout.decode()[-1000:])
            return run.stdout.decode()
        archives = {}
        for key, item in record['packages'].items():
            archive = path_under(prior, item['archive'])
            require(digest(archive) == item['sha256'], 'Archive changed: ' + key)
            doc = build.metadata(archive)
            require(doc['info']['name'] == item['identity'] and doc['info']['version'] == item['version'] and
                    doc['info']['arch'] == ('noarch' if key == 'wireless-regdb' else 'aarch64_cortex-a53') and
                    doc['info'].get('depends', []) == item['depends'],
                    'APK identity or dependencies differ: ' + key)
            dest = work / ('extract-' + key)
            build.apk.extract(native, work, archive, dest)
            require(build.archive_readback(doc, dest) == item['payload'], 'Payload changed: ' + key)
            archives[key] = archive
        root = work / 'empty-root'
        root.mkdir()
        base = ['--root', root, '--arch', 'aarch64_cortex-a53', '--repositories-file', '/dev/null']
        add = ['add', '--no-scripts', '--no-commit-hooks']
        call(*base, *add, '--initdb', '--usermode')
        positives = ['iw', 'wireless-regdb']
        omissions = {'libnl-tiny': 'libnl-tiny', 'libgcc': 'libgcc1'}
        wanted = {r['identity']: r['version'] for r in record['packages'].values()}
        for omit in (None, *omissions):
            index = work / ((omit or 'all') + '.adb')
            call('mkndx', '-o', index, *(file for k, file in archives.items() if k != omit))
            log = call(*base, '--repository', index, *add, '--simulate', *positives, okay=omit is None)
            if omit:
                require(omissions[omit] + ' (no such package)' in log, 'Unexpected solver rejection: ' + log)
            else:
                rows = re.findall(r'^\(\d+/\d+\) Installing (\S+) \(([^)]+)\)$', log, flags=re.M)
                require(len(rows) == len(wanted) and dict(rows) == wanted, 'Wrong simulated closure: ' + log)
        require(not call(*base, 'info').strip() and not (root / 'usr/sbin/iw').exists(),
                'A simulated package was installed')
    return dict(source_lock_sha256=record['source_lock_sha256'], receipt_sha256=RESULT, sources=record['sources'],
                packages={k:{n:v for n,v in row.items() if n in ('identity','version','sha256','elf','database_sha256')}
                          for k,row in record['packages'].items()}, solver=sorted(wanted), rejected_missing=omissions,
                package_scripts_executed=False, installed_on_router=False, world=False)


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))
