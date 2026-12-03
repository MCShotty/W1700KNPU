"""Resolve source archives from the selected GNU make world graph, including host-only dependencies."""
import argparse
from collections import deque
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / '2026-12-03-selected-world'))
import world_inputs as w

SUBDIR = '711b2af007dfaa6f3a876fa7c91c217c9817dc3d7bf8d0a41cdfdf214bf65e23'
CONFIG = 'd41b2e3ef05be05f11b0bba8f0b2d09f760d02bed18fb80128d387eac611401b'
RULE = re.compile(r'^([^#:\s][^:=\s]*):(?![=])(.*)$')
LEAF = re.compile(r'\$\(call subdir_(variant|btype),([^,()]+),([^,()]+),(compile|download),([^,()]+)\)')
STAMP = re.compile(r'\|\| \S*make .*? ([a-z]+/[a-z]+)$')


def database(lines):
    rules = {}
    inside = False
    current = None
    for line in lines:
        line = line.rstrip('\n')
        if line == '# Files':
            inside = True
            rules.clear()
            current = None
        elif line.startswith('# files hash-table stats:'):
            inside = False
        elif inside and (m := RULE.match(line)):
            current = (m[2].split(), [])
            rules[m[1]] = current
        elif inside and current and line.startswith('\t'):
            current[1].extend(LEAF.findall(line))
            if 'timestamp.pl -n ' in line:
                stamp = STAMP.search(line)
                w.need(stamp, 'Unrecognized recursive world stamp: ' + line)
                current[0].append(stamp[1])
    w.need(not inside and 'world' in rules, 'Incomplete make database')
    return rules


def walk(rules, roots, action):
    todo = deque(roots)
    seen, leaves = set(), {}
    while todo:
        key = todo.popleft()
        if key in seen:
            continue
        seen.add(key)
        deps, recipes = rules.get(key, ((), ()))
        todo.extend(deps)
        for kind, section, directory, target, variant in recipes:
            if action == target:
                leaves.setdefault((kind, section, directory, variant), set()).add(key)
    return leaves, seen


def selected(rules):
    compiled, reached = walk(rules, ['world'], 'compile')
    aggregate, _ = walk(rules, w.GOALS, 'download')
    goals = set()
    for keys in compiled.values():
        for key in keys:
            w.need(key.endswith('/compile'), 'Unexpected compiler goal: ' + key)
            goals.add(key.removesuffix('/compile') + '/download')
    queried, _ = walk(rules, goals, 'download')
    w.need(compiled.keys() <= queried.keys(), 'A selected host, package or variant has no matching query')
    return compiled, reached, aggregate, sorted(goals)


def fingerprints(rows):
    result = {}
    for row in rows:
        name, method = row['file'], row['method']
        w.need(w.SAFE.fullmatch(name) and not row['vendor_file'] and method in ('default', 'git', 'github_archive'),
               'Unsupported archive record: ' + name)
        pin = row['hash'] if method == 'default' else row['mirror_hash']
        w.need(re.fullmatch('[0-9a-f]{64}', pin) and result.setdefault(name, pin) == pin,
               'Missing/conflicting source SHA-256: ' + name)
    return dict(sorted(result.items()))


def run(build, out):
    build = build.absolute()
    w.known(build / '.config', CONFIG)
    w.known(build / 'include/download.mk', w.DOWNLOAD)
    subdir = w.known(build / 'include/subdir.mk', SUBDIR).read_text()
    box = w.known(w.HOST / '.local/npu-bwrap-xino-20261021/bin/bwrap', w.BWRAP)
    out.mkdir(mode=0o700)
    hook = out / 'download.mk'
    hook.write_text(w.instrument(build))
    # Keep the selected subdir, build type and variants. Ask its real registered
    # archive targets for metadata; no compiler or download method is invoked.
    start, end = subdir.index('log_make = '), subdir.index('ifdef CONFIG_AUTOREMOVE')
    subhook = out / 'subdir.mk'
    subhook.write_text(subdir[:start] +
        'log_make = +$(info W1700K-LEAF|$(1)|$(3)|$(4))$(SUBMAKE) $(subdir_make_opts) '
        '--eval="download:" download\n\n' + subdir[end:])
    # The inner OpenWrt make normally inherits these from include/toplevel.mk.
    env = dict(PATH='/usr/local/bin:/usr/bin:/bin', LC_ALL='C', HOME='/tmp', GIT_CONFIG_NOSYSTEM='1',
               HOST_OS=os.uname().sysname, HOST_ARCH=os.uname().machine,
               GNU_HOST_NAME=subprocess.check_output([build/'scripts/config.guess'], text=True).strip())
    ns = [box, '--unshare-all', '--die-with-parent', '--ro-bind', '/', '/', '--proc', '/proc',
          '--dev', '/dev', '--tmpfs', '/tmp', '--overlay-src', build, '--tmp-overlay', build, '--chdir', build]
    make = ['/usr/bin/make', '-r', '-j1', '--no-print-directory', 'OPENWRT_BUILD=1',
            'TOPDIR=' + str(build), 'DL_DIR=/tmp/empty-w1700k-dl']
    db = out / 'make-db.txt'
    with db.open('xb') as fp, (out/'db-errors.log').open('xb') as err:
        p = subprocess.run(ns + make + ['-spq', 'MAKECMDGOALS=world', '--eval=w1700k-db: ; @:', 'w1700k-db'],
                           env=env, stdout=fp, stderr=err, timeout=240)
    w.need(p.returncode in (0, 1) and not (out/'db-errors.log').stat().st_size, 'Cannot read selected make graph')
    with db.open() as fp:
        rules = database(fp)
    comp, visited, aggregate, goals = selected(rules)
    w.need('tools/lz4/compile' in rules['tools/erofs-utils/compile'][0] and 'tools/lz4/compile' in visited and
           {'tools/compile', 'toolchain/compile', 'target/compile', 'package/compile'} <= visited,
           'World graph is missing recursive build dependencies')
    log = out / 'archives.log'
    with log.open('xb') as fp:
        p = subprocess.run(ns + ['--ro-bind', hook, build/'include/download.mk', '--ro-bind', subhook,
                             build/'include/subdir.mk'] + make + ['V=s', *goals],
                           env=env, stdout=fp, stderr=subprocess.STDOUT, timeout=1800)
    w.need(p.returncode == 0, 'Archive query failed: ' + str(log))
    content = log.read_text(errors='replace')
    observed = {tuple(line.split('|')[1:]) for line in content.splitlines() if line.startswith('W1700K-LEAF|')}
    desired = {(s+'/'+d, v if k=='btype' else '', v if k=='variant' and v!='__default' else '')
               for k,s,d,v in comp}
    w.need(desired <= observed, 'Some selected make recipes were not queried: ' + str(sorted(desired-observed)))
    rows = w.parse(content, build, 'compile-closure')
    pins = fingerprints(rows)
    w.need(pins.get('lz4-1.10.0.tar.zst') == 'b168683fbeee4182f6f64bc216ad23f3b94edefbca9b8792dcd99ecd0a49f20f',
           'Missing selected LZ4 archive')
    w.save(out/'closure.json', dict(config=CONFIG, rules=[w.DOWNLOAD,SUBDIR], compiled=len(comp),
           missing_from_aggregate=[list(k) for k in sorted(comp.keys()-aggregate.keys())], queries=goals,
           directories=[list(k) for k in sorted(observed)], archives=pins, metadata_only=True, network=False))
    print('World archive closure',len(comp),'compile recipes,',len(pins),'archives',w.digest(out/'closure.json'),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('build',type=Path)
    p.add_argument('output',type=Path)
    a=p.parse_args()
    run(a.build,a.output)
