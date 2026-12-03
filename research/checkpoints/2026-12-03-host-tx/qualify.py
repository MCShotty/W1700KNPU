"""Local bounded prepare and module checks. Both older, still-running producers are read-only."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
HOST = Path('/home/captain/W1700KNPU')
SCRATCH = HOST / '.local/npu-build-scratch/native-c2'
AREA = SCRATCH / 'dec03-e5a5-tx1-audit'
SOURCE = SCRATCH / 'dec03-e5a5-source/.build/openwrt-ubi2-20261203-e5a5'
OLD_RADIO = SCRATCH / 'current-2cca-radio-a'
OLD_KBUILD = SCRATCH / 'current-2cca-kernel-c/kbuild'
CK = ROOT / 'research/checkpoints'
sys.path[:0] = [str(CK / '2026-12-03-selected-world'), str(HOST / 'tools')]
from source_cache import floors
from world_tree import env, sysbox, runtime_probe
from world_inputs import need, digest

UNITS = {'w1700k-e5a5-world-a.service': 1536 << 20,
         'w1700k-tx1-world-a.service': 1536 << 20,
         'w1700k-tx1-world-b.service': 1536 << 20,
         'w1700k-e5a5-full-raw-a.service': 384 << 20}
LOCK = '274a8623522a185e183edc1768920bacf718e8af423c93f9d760696bd15b4df7'
BASELINE = 'e4e47ec3301d06d1d557f33e3ad24ab255dc419daef8cb5620a6e35eb2c1b800'


def out(*args):
    return subprocess.check_output(args, text=True).strip()


def growth(group, limit):
    cg = Path('/sys/fs/cgroup') / Path(group).relative_to('/')
    need(int((cg / 'memory.max').read_text()) == limit and
         (cg / 'memory.swap.max').read_text().strip() == '0', 'Unknown worker limits')
    fields = dict(line.split() for line in (cg / 'memory.stat').read_text().splitlines())
    return max(0, limit - int(fields['anon']))


def admit(wait=120, *, cap=384 << 20):
    group = Path('/proc/self/cgroup').read_text().strip().split('::', 1)[1]
    need(cap in (384 << 20, 1536 << 20) and os.getpriority(os.PRIO_PROCESS, 0) >= 19,
         'Unexpected resource profile')
    storage = floors((36 << 30) + (1 << 30))
    end = time.monotonic() + wait
    while True:
        pending = {'this': growth(group, cap)}
        for unit, limit in UNITS.items():
            state = dict(s.split('=', 1) for s in out('systemctl', '--user', 'show', unit,
                         '-p', 'ControlGroup', '-p', 'ActiveState').splitlines())
            if state['ActiveState'] not in ('inactive', 'failed'):
                need(Path(state['ControlGroup']).name == unit, 'Unidentified active unit')
                if state['ControlGroup'] != group:
                    pending[unit] = growth(state['ControlGroup'], limit)
        win = int(out('powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                      '[Math]::Min([long](Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory * 1024,'
                      ' [long](Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory).AvailableBytes)'))
        linux = int(next(l.split()[1] for l in Path('/proc/meminfo').read_text().splitlines()
                         if l.startswith('MemAvailable:'))) * 1024
        required = (2 << 30) + sum(pending.values())
        if min(win, linux) > required:
            return dict(storage=storage, linux=linux, windows=win, required=required, pending=pending)
        need(time.monotonic() < end, f'Admission denied: Windows {win}, guest {linux}, required {required}')
        time.sleep(8)


def prepare(*, linked='dec03-e5a5-tx1', pin=LOCK, area=AREA):
    budget = admit()
    lockpath = ROOT / 'firmware/source-lock.json'
    need(ROOT == SCRATCH / linked and digest(lockpath) == pin and
         digest(SOURCE.parents[1] / 'firmware/source-lock.json') == BASELINE, 'Wrong project source')
    lock = json.loads(lockpath.read_bytes())
    build = ROOT / lock['build_directory']
    run = area / 'prep'
    need(not build.exists(), 'Refusing to modify a prepared checkout')
    for p in (run / 'home', run / 'build', build.parent):
        p.mkdir(parents=True, exist_ok=True)
    cmd = sysbox(shutil.which('bwrap'), run)
    cmd += ['--ro-bind', ROOT / 'firmware', '/project/firmware', '--bind', build.parent, '/project/.build']
    local = env()
    refs = [(SOURCE, lock['openwrt']['url'], lock['openwrt']['base'])] + [
        (SOURCE / 'feeds' / n, row['url'], row['commit']) for n, row in lock['feeds'].items()]
    local.update(GIT_CONFIG_COUNT=str(len(refs)), GIT_ALLOW_PROTOCOL='file')
    for i, (repo, url, commit) in enumerate(refs):
        need(out('git', '-C', repo, 'rev-parse', 'HEAD') == commit, 'Wrong public source')
        mount = '/sources/' + str(i)
        cmd += ['--ro-bind', repo / '.git', mount]
        local['GIT_CONFIG_KEY_' + str(i)] = 'url.file://' + mount + '.insteadOf'
        local['GIT_CONFIG_VALUE_' + str(i)] = url
    runtime_probe(cmd, local)
    with (run / 'prepare.log').open('xb') as log:
        subprocess.run(cmd + ['/usr/bin/python3', '-B', '/project/tools/prepare_build.py'],
                       env=local, check=True, stdout=log, stderr=subprocess.STDOUT, timeout=1200, umask=0o022)
    need((build / '.config').read_bytes() == (ROOT / 'firmware/build.config').read_bytes(), 'Config drift')
    return dict(lock=pin, budget=budget, repositories=len(refs), config=digest(build / '.config'))


def module(*, pin=LOCK, run=AREA / 'radio-b', expected_changes=('dma.c','mt76.h','npu.c')):
    budget = admit()
    lockpath = ROOT / 'firmware/source-lock.json'
    need(digest(lockpath) == pin, 'Unexpected selected lock')
    build = ROOT / json.loads(lockpath.read_bytes())['build_directory']
    need((build / '.config').read_bytes() == (ROOT / 'firmware/build.config').read_bytes(), 'Wrong config')
    archive = SCRATCH / 'dec03-e5a5-audit/mt76-dl/mt76-2026.10.28~0936617d.tar.zst'
    need(digest(archive) == '3a3844097e66021f21f0ec8508cb740ef6536a2243f74c47fd5a898edb26839f',
         'Wrong upstream radio archive')
    parent = OLD_RADIO / 'wireless-inputs.json'
    need(digest(parent) == '17fa2bb4acf2136692fb21072cb662cb22466f9bbf641c35081f86c779a81e30' and
         digest(OLD_KBUILD.parent / 'kernel-result.json') ==
         'c68f9d9e2c24382b64eecb768131de10d8d2c5e6b25c0c4203c8dd0a8bbfd0ef', 'Wrong Kbuild/recipe')
    command = json.loads(parent.read_bytes())['proof']['commands'][1]
    oldbuild = next(a.split('=', 1)[1] for a in command if a.startswith('TOPDIR='))
    stage = OLD_RADIO / 'work/stage'
    hostbin = HOST / '.build/merged-openwrt/staging_dir/host/bin'
    tc = next(a.split('=', 1)[1] for a in command if a.startswith('TOOLCHAIN_DIR='))
    run.mkdir(mode=0o700)
    mt = run / 'mt76'
    mt.mkdir()
    sandbox = [shutil.which('bwrap'), '--unshare-all', '--die-with-parent', '--new-session',
               '--cap-drop', 'ALL', '--ro-bind', '/', '/', '--bind', run, run,
               '--tmpfs', '/tmp', '--proc', '/proc', '--dev', '/dev']
    local = dict(PATH=f'{tc}/bin:{hostbin}:/usr/bin:/bin', HOME='/tmp', LC_ALL='C',
                 STAGING_DIR=str(stage), PYTHONDONTWRITEBYTECODE='1')
    pkg = build / 'package/kernel/mt76'
    patches = sorted((pkg / 'patches').glob('*.patch'))
    need(len(patches) == 12 and patches[-1].name.startswith('902-'), 'Unexpected patch series')
    with (run / 'prepare.log').open('xb') as log:
        subprocess.run(sandbox + ['tar', '--use-compress-program=' + str(hostbin / 'zstd'), '--strip-components=1',
                       '-xf', archive, '-C', mt], check=True, stdout=log, stderr=subprocess.STDOUT, env=local)
        # OpenWrt records the newest ordinary archive source mtime before applying patches.
        latest = max(p.stat().st_mtime_ns // 10**9 for p in mt.rglob('*')
                     if p.is_file() and not p.is_symlink() and not p.name.startswith('.') and p.name != 'version.date')
        with (mt / 'version.date').open('x') as stamp:
            print(latest, file=stamp)
        subprocess.run(sandbox + [build / 'scripts/patch-kernel.sh', mt, pkg / 'patches', '*.patch'],
                       check=True, stdout=log, stderr=subprocess.STDOUT, env=local)
    baseline = SCRATCH / 'dec03-e5a5-audit/mt76-native-c/linux-airoha_an7581/mt76-2026.10.28~0936617d'
    def roster(path):
        return {p.relative_to(path).as_posix():digest(p) for p in path.rglob('*') if p.is_file()
                and not p.name.startswith('.prepared_')}
    before, after = roster(baseline), roster(mt)
    changed = sorted(n for n in before if before[n] != after.get(n))
    need(before.keys() == after.keys() and changed == sorted(expected_changes), 'Unintended source changes')
    args = ['PKG_BUILD_DIR=' + str(mt) if a.startswith('PKG_BUILD_DIR=') else a.replace(oldbuild, str(build))
            for a in command]
    with (run / 'build.log').open('xb') as log:
        subprocess.run(sandbox + args, env=local, check=True, stdin=subprocess.DEVNULL,
                       stdout=log, stderr=subprocess.STDOUT, timeout=1200)
    products = {p.relative_to(mt).as_posix():digest(p) for p in sorted(mt.rglob('*.ko'))}
    need({'mt76.ko', 'mt76-connac-lib.ko', 'mt7996/mt7996e.ko'} <= products.keys(), 'Radio modules missing')
    return dict(lock=pin, budget=budget, archive=digest(archive), kernel_receipt=digest(OLD_KBUILD.parent /
                'kernel-result.json'), sources=len(after), changed=changed,
                patches=[p.name for p in patches], products=products)


if __name__ == '__main__':
    jobs = {'prepare': prepare, 'module': module}
    if len(sys.argv) != 2 or sys.argv[1] not in jobs:
        raise SystemExit('expected: prepare or module')
    result = jobs[sys.argv[1]]()
    with (AREA / (sys.argv[1] + '-result.json')).open('x') as stream:
        print(json.dumps(result, indent=2), file=stream)
    print(json.dumps(result, indent=2))
